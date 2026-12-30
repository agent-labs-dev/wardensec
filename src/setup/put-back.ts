import { inRegion } from "../install/aws.js";
import type { AwsCaller } from "../install/aws-call.js";
import type { ActId } from "./act.js";
import type { Journal } from "./journal.js";
import { describeOneStack } from "./stack-reads.js";
import { rolledBackUpdateToken } from "./watch.js";

type JournalRow = ReturnType<Journal["lines"]>[number];

/** The journal line of a stack change that AWS did not keep. */
export const isPutBack = (row: JournalRow) => row.event === "failed" && row.status === "rolled_back";

/**
 * Whether the last change this setup executed on this exact stack is one that AWS put back. The stack then stands as it
 * did before that change, and the same approved change may be sent again as a new change set.
 */
export function lastChangePutBack(lines: readonly JournalRow[], stackId: string): boolean {
  const ours = lines.filter((l) => l.stack_id === stackId);
  const sent = ours.map((l) => l.event).lastIndexOf("executed");
  return sent >= 0 && ours.slice(sent).some(isPutBack);
}

/**
 * A rollback can end while setup is not watching it: the watch ran out, the sign-in ended, the computer was closed. The
 * journal then stops at the execute. This writes the end the watch would have written, and only when the stack's events
 * show that the update AWS put back is the very one this setup executed last. Anything else stays as it is, and the
 * steps that follow refuse it. Returns setup's own stacks whose rollback CloudFormation could not finish.
 */
export async function readUnseenRollbacks(
  aws: AwsCaller,
  journal: Pick<Journal, "lines" | "append">,
  now: Date,
): Promise<readonly { stackId: string; region: string }[]> {
  const open = new Map<string, { sent: JournalRow; seen: boolean }>();
  for (const line of journal.lines()) {
    if (line.stack_id === undefined) continue;
    const held = open.get(line.stack_id);
    if (line.event === "executed") open.set(line.stack_id, { sent: line, seen: false });
    else if (line.event === "verified" || line.event === "diverged") open.delete(line.stack_id);
    else if (held !== undefined && isPutBack(line)) held.seen = true;
  }
  const stuck: { stackId: string; region: string }[] = [];
  for (const [stackId, { sent, seen }] of open) {
    const region = /^arn:[^:]+:cloudformation:([^:]+):[0-9]{12}:stack\/[^/]+\//.exec(stackId)?.[1];
    if (region === undefined || sent.client_token === undefined) continue;
    const reads = inRegion(aws, region);
    const live = await describeOneStack(reads, stackId, true).catch(() => null);
    const status = live?.StackId === stackId ? live.StackStatus : undefined;
    if (status !== "UPDATE_ROLLBACK_COMPLETE" && status !== "UPDATE_ROLLBACK_FAILED") continue;
    if (!seen) {
      if ((await rolledBackUpdateToken(reads, stackId, region).catch(() => null)) !== sent.client_token) continue;
      journal.append(
        {
          act_id: sent.act_id as ActId,
          event: "failed",
          status: "rolled_back",
          reason: "AWS put this change back while setup was not watching.",
          ...(sent.plan_sha256 === undefined ? {} : { plan_sha256: sent.plan_sha256 }),
          stack_id: stackId,
          ...(sent.change_set_id === undefined ? {} : { change_set_id: sent.change_set_id }),
        },
        now,
      );
    }
    if (status === "UPDATE_ROLLBACK_FAILED") stuck.push({ stackId, region });
  }
  return stuck;
}
