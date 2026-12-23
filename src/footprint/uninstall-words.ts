import type { APPLIER_SURVIVORS, SurvivorReason } from "./survivors.js";

export const UNINSTALL_PROGRESS_SOURCE = "Reported by the uninstall command, including each step and the final search.";

export const INCOMPLETE_SCAN = "Signed removal refuses while the inventory is incomplete. Wait for the next full scan.";
export const DEFEND_EMPTY = "Defend holds nothing.";
export const VERIFY_INCOMPLETE =
  "Run warden footprint --after-uninstall to check what remains. The list above is incomplete.";
export const BUCKET_CONTENTS = "Each bucket is removed with its contents at the time of removal.";
export const KUBE_CLEANUP_PENDING = "The approved Kubernetes cleanup still has objects or dependants present.";
export const KUBE_CLEANUP_UNREAD = "The removal service could not verify the approved Kubernetes cleanup.";
export const ALB_PROTECTION_UNVERIFIED =
  "The approved load balancer did not report exactly one deletion protection setting with the value false.";
export const RETIRING_PREVIEW_INCOMPLETE =
  "CloudFormation did not identify every resource change in the release update. The change set was left unexecuted.";
export const replacementUnverified = (repository: string) =>
  `CloudFormation did not confirm Replacement False for ${repository}. The release change set was left unexecuted.`;
export const retiringLine = (parameters: Readonly<Record<string, string>>) =>
  "Release stack update: " +
  Object.entries(parameters)
    .map(([name, source]) => name + " = " + source)
    .join(", ") +
  ".";

/** The plan's line for the first act of an ECS removal (src/install/ecs-scanner-stop.ts). */
export const SCANNER_STOP_STEP = "Stop the scheduled scanner and any scanner task still running or waiting to start.";
export const scannerScheduleResult = (absent: boolean) =>
  absent ? "The scanner schedule is absent." : "The scanner schedule is disabled.";
export const scannerScheduleUnverified = (code: string) => `Could not confirm the scanner schedule is off (${code}).`;
export const serviceTaskUnverified = (task: string, service: string) =>
  `Task ${task} names service ${service}. Its ownership by a standing service of this stack could not be verified.`;
export const scheduleNotDeclared = (schedule: string, stack: string) =>
  `The schedule ${schedule} does not match what ${stack} declares (its target, role or task definition differ). Removal stopped.`;
export const scheduleStillOn = (schedule: string) =>
  `The schedule ${schedule} still reads ENABLED after it was turned off. Nothing else was stopped.`;
export const tasksStopping = (n: number, cluster: string) =>
  `Still waiting for ${n} ${n === 1 ? "task" : "tasks"} in cluster ${cluster} to stop.`;
export const foreignTask = (task: string, definition: string, startedBy: string, status: string, cluster: string) =>
  `Task ${task} in cluster ${cluster} runs ${definition}, which is not one of this install's own task definitions (started by ${startedBy}, ${status}). It was left in the cluster. Move it out of the cluster before running warden uninstall again.`;
export const tasksDidNotStop = (n: number, cluster: string, minutes: number, tasks: readonly string[]) =>
  `${n} of this install's tasks in cluster ${cluster} did not stop within ${minutes} minutes: ${tasks.join(", ")}${n > tasks.length ? ` (first ${tasks.length})` : ""}. Run warden uninstall again to check the remaining tasks before retrying the stack.`;

/** The EKS access entry of the node role the cluster stack made, which no step removes, and how to remove it. */
export const nodeAccessEntryStays = (o: {
  readonly role: string;
  readonly cluster: string;
  readonly account: string;
  readonly region: string;
  readonly partition: string;
}) =>
  `  EKS access entry for role arn:${o.partition}:iam::${o.account}:role/${o.role} in cluster ${o.cluster}, ${o.account}/${o.region}: EKS made it with Warden's node group and keeps it after the group and the role are deleted. It carries no install tag, so the final search does not list it. Remove it with: aws eks delete-access-entry --region ${o.region} --cluster-name ${o.cluster} --principal-arn arn:${o.partition}:iam::${o.account}:role/${o.role}`;

/** The kinds that stay, in words: the AWS resource type is for the inventory, not for a person's eye. */
export const KIND_WORDS: Readonly<Record<string, string>> = Object.freeze({
  "AWS::S3::Bucket": "S3 bucket",
  "AWS::S3::BucketPolicy": "S3 bucket policy",
  "AWS::KMS::Key": "encryption key",
  "AWS::KMS::Alias": "key alias",
  "AWS::Logs::LogGroup": "log group",
  "AWS::Cognito::UserPool": "sign-in user pool",
  "AWS::Route53::HostedZone": "DNS zone",
  "AWS::IAM::ManagedPolicy": "managed policy",
  "AWS::IAM::OIDCProvider": "cluster sign-in provider",
  "AWS::EKS::Addon": "cluster add-on",
  "AWS::CloudTrail::Trail": "trail",
  "AWS::ECS::TaskDefinition": "task definition",
  "AWS::ECS::Cluster": "ECS cluster",
  "AWS::SecretsManager::Secret": "secret",
  "AWS::IAM::ServiceLinkedRole": "service-linked role",
  "AWS::Signer::SigningProfile": "signing profile",
});

export const APPLIER_DISPOSITIONS: Readonly<Record<string, string>> = Object.freeze({
  ApplierJournal:
    "The applier journal keeps deployment claims and results. Ask the deployment custodian to review the records before retiring the bucket.",
  ApplierJournalCustody:
    "The journal policy keeps deployment records under the original custodian's control. That custodian must review any change to the policy.",
  DeploymentArtifacts:
    "The artifacts bucket keeps deployment templates and code. Have the deployment custodian check which versions are still needed.",
  DeploymentArtifactCustody:
    "The artifacts policy protects the stored templates and code after the applier role is gone. Keep the original deployment custodian available to change the policy.",
} satisfies Record<(typeof APPLIER_SURVIVORS)[number], string>);

export const SURVIVOR_SENTENCES: Readonly<Record<SurvivorReason, string>> = Object.freeze({
  access_logs:
    "Kept as the record of who reached the console. While the console endpoint stack stands, its bucket policy prevents deletion of log versions. Removing that stack removes the policy. From then on, your account permissions protect the logs. You can delete the bucket yourself after reviewing them.",
  object_lock:
    "When uninstall removes the stack, it also removes the bucket policy. From then on, your account permissions decide who can list the bucket and read its contents. Object Lock still prevents deletion of each locked version until its retention ends.",
  ledger_key:
    "This key protected the ledger log group that uninstall removes. After confirming removal and checking for other uses, an administrator can remove the alias and schedule key deletion. The buckets under Object Lock use S3 encryption.",
  keeper_decides: "Kept because something Warden did not make may rely on it; remove it yourself if nothing does.",
  undeclared: "Carries the install's tag but no template declares it; look at it before removing it.",
  only_trail: "Kept because it is the account's only trail; removing it would leave the account unrecorded.",
  trail_kept: "Kept because you chose to keep it.",
  canceled_signing_profile:
    "CloudFormation cancels this signing profile when it removes Warden's main stack. AWS keeps the canceled record. It has no running cost.",
  scheduled_secrets_key: "Removal schedules this key for deletion. AWS deletes it after the waiting period.",
  ecr_service_linked_role:
    "The image cache uses this account-wide role. Warden leaves it in place because other cache rules may use it. The role itself has no running cost.",
  inactive_record:
    "AWS keeps an inactive ECS cluster record after deletion. It runs nothing, costs nothing and cannot be removed.",
  service_linked_role:
    "AWS made this role for the whole account when the first ECS cluster was created, and other ECS use in the account may rely on it, so Warden leaves it. Delete it in IAM if nothing in the account uses ECS.",
});

/** One named row in the signed, stopped and edge removal cards. */
export const keptResourceText = (
  name: string,
  kind: string,
  where: string,
  reason: SurvivorReason,
  ifPresent = false,
  logical?: string,
): string => {
  const explanation =
    reason === "keeper_decides" && logical && Object.hasOwn(APPLIER_DISPOSITIONS, logical)
      ? APPLIER_DISPOSITIONS[logical]
      : SURVIVOR_SENTENCES[reason];
  return `  ${name} (${KIND_WORDS[kind] ?? kind})${where}${ifPresent ? " (if present)" : ""}: ${explanation}`;
};

// ---- the after-uninstall search: what the install's tag still finds, by what each resource really is ----

const utc = (ms: number): string => `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;

/** The class of AWS's records of deleted resources, said once above them. */
export const AWS_RECORDS = "AWS records for resources deleted or being deleted. Some records remain after deletion.";

/** What a record's state means, as read: the state AWS answered, and the date AWS gave for its deletion, if any. */
export const recordWords = (state: string, until?: number): string =>
  until === undefined ? state : `${state}, AWS deletes it after ${utc(until)}`;

/** A resource whose state could not be read, with the command that reads it. */
export const uncheckedWords = (command: string): string => `its state could not be read. Read it with: ${command}`;

/** The count of what the search found, by class; the lists under it say which. */
export function afterUninstallCount(c: {
  readonly left: number;
  readonly stray: number;
  readonly unread: number;
  readonly records: number;
  readonly administrator?: number;
}): string {
  const records =
    c.records === 1 ? "1 is AWS's record of a deleted resource" : `${c.records} are AWS's records of deleted resources`;
  const groups = c.administrator
    ? `${c.administrator} ${c.administrator === 1 ? "is an administrator network group" : "are administrator network groups"}; `
    : "";
  return `After uninstall: ${c.left} left; ${c.stray} of them should not be there; ${groups}${c.unread === 0 ? "" : `${c.unread} could not be checked; `}${records}.`;
}

/** Why the administrator's network groups are left, beside the command that removes them. */
export const ADMINISTRATOR_GROUPS =
  "These security groups belong to the network stack the administrator approved for this install. The uninstall never deletes them. The administrator removes them with the network cleanup command.";

/** A deletion AWS has scheduled and carries out by itself, in the final "What stays" text. */
export const scheduledStays = (resource: string, place: string, until: number): string =>
  `  ${resource} in ${place}: scheduled for deletion; AWS deletes it after ${utc(until)}. Until then it cannot be used, and an administrator could still cancel the deletion.`;

// ---- what stays beside the AWS resources: the cluster's kept objects, the records in your zone, kept settings ----

/** Why the retire grants stay harmless once the removal has finished; said in a terminal and on the console alike. */
export const RETIRE_GROUP =
  "they bind group wardensec-retire, whose only access entry goes with wardensec-gate, so once the removal has finished no one holds them";

/** Why the namespace stays. */
export const NAMESPACE_KEPT_WHY = "it may still hold Lease wardensec-lane and objects the removal did not read";

/** Why Role and RoleBinding retire stay in it. */
export const NAMESPACED_GRANTS_WHY = "kept so the removal could read back what it deleted";

/** Why ClusterRole and ClusterRoleBinding wardensec-retire stay; `n` is how many of the pair are named. */
export const clusterGrantsWhy = "the administrator removes cluster access objects by recorded UID";

/** The commands a person runs for what the cluster keeps: the terminal's list prints them, the console points to it. */
export const KEPT_IN_CLUSTER_COMMANDS = Object.freeze({
  read_namespace: "kubectl get namespace wardensec",
  delete_namespace: "kubectl delete namespace wardensec",
  delete_namespaced: (objects: readonly string[]) => `kubectl -n wardensec delete ${objects.join(" ")}`,
  // The shared guard lets only group wardensec-retire delete these grants, and the removal ends that group's access.
  // Kubernetes exempts admission bindings from admission policies, so the administrator can take this one away first.
  delete_shared_guard: "kubectl delete validatingadmissionpolicybinding/wardensec-guard-shared",
  delete_cluster_grants: "kubectl delete clusterrolebinding/wardensec-retire clusterrole/wardensec-retire",
});

/** The namespace, with what Kubernetes itself put in it, kept for a person to check. */
export const namespaceStays = (cluster: string, inside: readonly string[], command: string) =>
  `  Namespace wardensec in cluster ${cluster}${inside.length === 0 ? "" : `, with ${inside.join(", ")}`}: ${NAMESPACE_KEPT_WHY}. Delete it and everything in it with: ${command}`;

/** Role and RoleBinding retire in the kept namespace. */
export const namespacedGrantsStay = (cluster: string, names: readonly string[], command: string) =>
  `  ${names.join(" and ")} in ${cluster}/wardensec: ${NAMESPACED_GRANTS_WHY}; ${RETIRE_GROUP}. ${names.length === 1 ? "It goes" : "They go"} with the namespace, or delete ${names.length === 1 ? "it" : "them"} with: ${command}`;

/** ClusterRole and ClusterRoleBinding wardensec-retire. */
export const clusterGrantsStay = (cluster: string, names: readonly string[], command: string) =>
  `  ${names.join(" and ")} in cluster ${cluster}: ${clusterGrantsWhy}; ${RETIRE_GROUP}. The access cleanup command printed when the removal finishes deletes them with Warden's admission policies. To delete only these yourself, wait until the removal has finished, then remove their guard before them. If Kubernetes refuses the second command, wait a few seconds and repeat it: ${command}`;

/** A certificate-validation record by its exact name, as the certificate gave it before the removal. */
export const validationRecordStays = (r: { name: string; type: string; zone: string; value?: string }) =>
  `  ${r.name} (${r.type} record${r.value ? ` to ${r.value}` : ""}) in hosted zone ${r.zone}. Delete it after wardensec-edge is gone if the value still matches.`;

/** The validation records when the certificate could not be read for their names: each host's own. */
export const validationRecordsStay = (hosts: readonly string[]) =>
  `  The exact certificate-validation records for ${hosts.join(" and ")} could not be read. Check their names and values before removing any DNS records.`;

export const AUTHORITY_ACCESS_AFTER_HUB =
  "Warden's bucket policy ends when Warden's main stack is removed. Your account's IAM rules then decide who can read it or add versions.";
export const FINDINGS_ACCESS_AFTER_HUB =
  "Removing Warden's main stack deletes Warden's findings bucket policy and keeps the locked versions. Your account's IAM then controls access. Before removal, have your account administrator designate a reader, authorize version listing and reads only for the required findings, and revoke broader access if needed. After removal, verify that the designated reader can retrieve the required versions and that an undesignated role is denied.";
export const APPLIER_CUSTODY_AFTER_REMOVAL =
  "The deployment artifacts and the applier's record of applied deployments keep their custody policies. Before removal, confirm that the original deployment custodian remains available for policy changes after the applier role is gone.";
export const AUTHORITY_LOCK_PLAN =
  "Warden will read and show which kept versions are protected by Object Lock after Warden's main stack is removed.";

/** A kept bucket's notification setting, which its stack's delete leaves on the bucket with the rest of it. */
export const STATE_NOTIFICATION =
  "Its upload notification is left set as the stack made it: it names Defend's function wardensec-defend, which the removal deletes, so it invokes nothing.";
export const AUTHORITY_NOTIFICATION =
  "Its EventBridge notification is left on as the stack made it: S3 still sends its object events to the account's default event bus, and the rule that read them goes with wardensec-gate, so nothing of Warden's acts on them.";

/** A survivor the final search found but could not read the state of. */
export const uncheckedStays = (what: string, command: string) =>
  `  ${what}: could not check; ${uncheckedWords(command)}`;

export function fenceAttachmentWords(names: readonly string[] | null, policyArn: string): string[] {
  const policyName = policyArn.split("/").at(-1);
  if (names === null) return [`Warden keeps ${policyArn} because it could not verify every attachment.`];
  return names.map((entry) => {
    const line = `${entry} stays fenced by ${policyName} until an administrator releases it.`;
    const match = /^(role|user|group) ([\w+=,.@-]+)( \(permissions boundary\))?$/.exec(entry);
    if (
      match === null ||
      !/^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:policy\/wardensec\/Wardensec-Defend-Fence-[a-z2-7]{8}$/.test(policyArn)
    )
      return line;
    const [, kind, name, boundary] = match;
    if (boundary) {
      const entity = kind === "role" ? "Role" : "User";
      const read = `aws iam get-${kind} --${kind}-name '${name}' --query '${entity}.PermissionsBoundary.PermissionsBoundaryArn' --output text`;
      return `${line} In your AWS administrator session, release with [ "$(${read})" = '${policyArn}' ] && aws iam delete-${kind}-permissions-boundary --${kind}-name '${name}'`;
    }
    return `${line} In your AWS administrator session, release with aws iam detach-${kind}-policy --${kind}-name '${name}' --policy-arn '${policyArn}'`;
  });
}
