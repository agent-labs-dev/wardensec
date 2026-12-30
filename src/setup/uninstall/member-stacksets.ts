import { stackSetOf } from "../../footprint/expected.js";
import type { PlanStep } from "../../footprint/uninstall-plan.js";
import {
  EARLIER_MEMBER_STEP,
  MEMBER_STANDS_AFTER_HUB,
  MEMBER_STANDS_STILL,
  withStoppedWords,
} from "../../footprint/uninstall-words.js";
import type { AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { codeOf } from "../../install/retained.js";
import { Any } from "../../install/uninstall-ports-model.js";
import type { StepRun } from "./execute.js";

// The member StackSets as an uninstall's steps: only read, and done when AWS does not find them. Defend's is
// self-managed in this account, by its own administrator. Watch's goes with wardensec-org, so only v0.1.0's plans number
// it. Those plans name each StackSet by the name AWS gave an instance's stack.

/** Whether the step's StackSet is gone, looked up by the StackSet's own name. */
export async function memberStackSet(admin: AwsCaller, step: PlanStep): Promise<StepRun> {
  const StackSetName = stackSetOf(step.target) ?? step.target;
  const defends = StackSetName === STACK_NAMES.memberDefend;
  for (const as of defends ? [{}] : [{ CallAs: "DELEGATED_ADMIN" }, {}]) {
    try {
      await admin.call("cloudformation", "DescribeStackSet", { StackSetName, ...as }, Any);
    } catch (e) {
      if (codeOf(e) === "StackSetNotFoundException") continue;
      return { failed: codeOf(e) };
    }
    return defends ? { failed: "MemberDefendStands" } : { failed: "ManagementAccountAct", detail: EARLIER_MEMBER_STEP };
  }
  return "absent";
}

/**
 * Whether a step an earlier run recorded absent still counts. v0.1.0 looked for the StackSet by an instance's stack
 * name, which AWS never finds, so that record may be of one that stands. Watch's goes with wardensec-org after this
 * uninstall and is only said. Defend's stops the uninstall until its administrator is done.
 */
export async function memberStackSetSettled(
  admin: AwsCaller,
  step: PlanStep,
  report?: (line: string) => void,
): Promise<boolean> {
  const now = withStoppedWords(await memberStackSet(admin, step));
  if (typeof now === "string") return now === "absent";
  const stands = now.failed === "ManagementAccountAct";
  if (!stands && now.detail) report?.(now.detail);
  if (stands && step.action === "delete_stackset") report?.(MEMBER_STANDS_STILL);
  return stands;
}

export const isMemberStackSetStep = (step: PlanStep): boolean =>
  step.action === "delete_stackset_instances" || step.action === "delete_stackset";

/**
 * After the approval has ended: the StackSets the plan's steps name that stand or could not be read, by the StackSet's
 * own name, each with its lines and the steps it leaves open. Read again whatever an earlier run recorded, for the
 * reason above. It only reads.
 */
export async function memberStackSetsLeft(
  admin: AwsCaller,
  steps: readonly PlanStep[],
  scope: { readonly account: string; readonly region: string },
): Promise<{ readonly steps: readonly number[]; readonly lines: readonly string[] }[]> {
  const byName = new Map<string, PlanStep[]>();
  for (const step of steps.filter(isMemberStackSetStep)) {
    const name = stackSetOf(step.target) ?? step.target;
    byName.set(name, [...(byName.get(name) ?? []), step]);
  }
  const left = [];
  for (const [name, named] of byName) {
    const now = withStoppedWords(await memberStackSet(admin, named[0] as PlanStep));
    if (now === "absent") continue;
    const failed = typeof now === "string" ? now : now.failed;
    const defends = name === STACK_NAMES.memberDefend;
    const said =
      failed === "ManagementAccountAct"
        ? MEMBER_STANDS_AFTER_HUB
        : failed === "MemberDefendStands" && typeof now !== "string" && now.detail
          ? now.detail
          : `The StackSet ${name} could not be read (${failed}), so whether it still stands is not known.`;
    const cli = `aws --region ${scope.region} cloudformation`;
    left.push({
      steps: named.map((step) => step.n),
      lines: [
        said,
        `Inspect ${name} from ${defends ? `account ${scope.account}` : "the management account"} with \`${cli} list-stack-instances --stack-set-name ${name}\` and \`${cli} describe-stack-set --stack-set-name ${name}\`.`,
      ],
    });
  }
  return left;
}
