import { inProgress, type StackRef } from "../install/deploy-window.js";

// CloudFormation refuses to refactor (CreateStackRefactor) a stack that has any stack policy attached, so each ring
// gives every deployed stack without one the permissive policy, which never refuses the gate's own updates. In-progress
// stacks wait for the next ring; a failed read or write is reported and retried then.

export interface StackPolicyPort {
  /** Null when the stack does not exist. */
  status(ref: StackRef): Promise<string | null>;
  /** Null when the stack has no policy. */
  policy(ref: StackRef): Promise<string | null>;
  /** Sets the one permissive stack policy. */
  protect(ref: StackRef): Promise<void>;
}

export interface StackPolicyOutcome {
  readonly protected: readonly StackRef[];
  readonly later: readonly StackRef[];
  readonly failed: readonly StackRef[];
}

/** Gives every stack of `targets` that exists, is not in progress and holds no stack policy the permissive one. */
export async function protectFromRefactor(
  port: StackPolicyPort,
  targets: readonly StackRef[],
): Promise<StackPolicyOutcome> {
  const done: StackRef[] = [];
  const later: StackRef[] = [];
  const failed: StackRef[] = [];
  for (const ref of targets) {
    try {
      const status = await port.status(ref);
      if (status === null) continue;
      if (inProgress(status) || status === "REVIEW_IN_PROGRESS") {
        later.push(ref);
        continue;
      }
      if ((await port.policy(ref)) !== null) continue;
      await port.protect(ref);
      done.push(ref);
    } catch {
      failed.push(ref);
    }
  }
  return { protected: done, later, failed };
}
