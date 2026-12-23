export function ecsRemovalDetail(
  id: string,
  token: string,
  cause: "tasks" | "failed" | "DELETE_FAILED" | "DELETE_COMPLETE" | "unread" | "absent",
): string {
  if (cause === "tasks")
    return `${id}: removal token ${token} reached DELETE_FAILED because the ECS cluster contains tasks (ClusterContainsTasks). Run warden uninstall with the original journal to check which tasks remain and stop this install's standalone tasks.`;
  if (cause === "failed")
    return `${id}: removal token ${token} reached DELETE_FAILED. Inspect this operation's CloudFormation events and obtain an approved remedy before retrying removal.`;
  if (cause === "absent")
    return `${id}: original stack is absent without verified completion for removal token ${token}. Keep the original journal and observe this operation; do not send another delete until this operation is verified.`;
  if (cause === "unread")
    return `${id}: original stack state could not be verified for removal token ${token}. Keep the original journal and observe this operation; do not send another delete until this operation is verified.`;
  const status = cause;
  return `${id}: ${status} could not be attributed to removal token ${token}. Keep the original journal and observe this operation; do not send another delete until this operation is verified.`;
}

/** Accept only the closed removal sentences, never arbitrary backend or provider prose. */
export function isEcsRemovalDetail(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 2048) return false;
  const m =
    /^(arn:aws(?:-[a-z]+)*:cloudformation:[a-z0-9-]{1,32}:[0-9]{12}:stack\/wardensec-ecs\/[a-f0-9-]{36}): (?:removal token|original stack is absent without verified completion for removal token|original stack state could not be verified for removal token|DELETE_FAILED could not be attributed to removal token|DELETE_COMPLETE could not be attributed to removal token) ([a-zA-Z0-9][-a-zA-Z0-9]{0,127})[. ]/.exec(
      value,
    );
  return (
    m !== null &&
    (["tasks", "failed", "DELETE_FAILED", "DELETE_COMPLETE", "unread", "absent"] as const).some(
      (cause) => value === ecsRemovalDetail(m[1] ?? "", m[2] ?? "", cause),
    )
  );
}
