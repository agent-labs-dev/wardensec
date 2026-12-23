// The session modes each action may run in, read from the action table.
//
//   observe   every action: the reads that observe the target and record its prior
//   confirm   every AWS action: CloudTrail lookups for its calls (Kubernetes is confirmed by the audit log)
//   act       every action: its forward steps
//   revert    every action: its inverse steps
//   prepare   an action with a step that makes an inert object of its own first (the isolation group)
//   dryrun    an action with a forward step whose every call has a real dry run (EC2, Auto Scaling, Kubernetes)
//
// The act role's generated statements (tools/defend-policy.ts) and the binding of a step to a mode (tags.ts) are held
// to this table: no statement admits an action in a mode it does not have (tools/defend-iam.test.ts). The new rows of
// get exactly what their steps need: the fences and the perimeter have no dry run (IAM and Lambda have none) and
// nothing to prepare.

import { DEFEND_ACTIONS, type DefendAction, STEP_OPS, type StepOp } from "./actions/table.js";
import type { SessionMode } from "./parse.js";

const DRY = /^(ec2|autoscaling|k8s):/;

function forwardOps(a: DefendAction): readonly StepOp[] {
  return [...a.apply.steps, ...(a.alternate?.steps ?? [])];
}

/** The modes one action may run in, in SESSION_MODES order. */
export function modesOf(a: DefendAction): readonly SessionMode[] {
  const ops = forwardOps(a);
  const out: SessionMode[] = ["observe"];
  if (ops.includes("prepare_isolation_group")) out.push("prepare");
  if (
    a.target !== "ecs.task" &&
    ops.some((op) => op !== "prepare_isolation_group" && STEP_OPS[op].api.every((x) => DRY.test(x)))
  ) {
    out.push("dryrun");
  }
  out.push("act", "revert");
  if (a.cloud === "aws") out.push("confirm");
  return Object.freeze(out);
}

/** Regional CloudTrail read session only. */
export const CREATION_HISTORY_SESSION = { id: "aws.iam.creation_history.read", mode: "confirm" } as const;

/** Session modes by action or read-only session id. */
export const ACTION_MODES: Readonly<Record<string, readonly SessionMode[]>> = Object.freeze({
  ...Object.fromEntries((DEFEND_ACTIONS as readonly DefendAction[]).map((a) => [a.id, modesOf(a)])),
  [CREATION_HISTORY_SESSION.id]: [CREATION_HISTORY_SESSION.mode],
});
