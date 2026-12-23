import { AwsCallError } from "../install/aws-call.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { CloudFormationOutcomeUnknown, readCloudFormationOutcome } from "../install/cfn-reconciliation.js";
import { readWindowHold } from "../install/deploy-window.js";
import { ChangeSetOut } from "./changeset.js";
import type { ExecuteActDeps, Prepared } from "./execute.js";
import type { LocalStackOps } from "./gate-client.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { watchStack } from "./watch.js";

/** Read the exact recorded stack operation before the act engine considers another dispatch. */
export async function readPreparedExecution(deps: ExecuteActDeps, prepared: Prepared, budgetMs: number) {
  const act = prepared.act;
  const stack = act.stack;
  if (!stack) return null;
  const closed = new Map<string, number>();
  const receipt = [...deps.journal.lines()].reverse().find((line) => {
    if (line.act_id !== act.id || line.plan_sha256 !== prepared.planSha256 || line.event !== "stack_event")
      return false;
    const identity = JSON.stringify([line.stack_id, line.change_set_id, line.client_token]);
    const closings = closed.get(identity) ?? 0;
    if (line.status === "ExecuteChangeSet not sent") closed.set(identity, closings + 1);
    if (line.status !== "ExecuteChangeSet prepared") return false;
    if (closings === 0) return true;
    closed.set(identity, closings - 1);
    return false;
  });
  if (!receipt) return null;
  const { stack_id: stackId, change_set_id: changeSetId, client_token: token } = receipt;
  const partition = /^arn:(aws(?:-[a-z]+)*):/.exec(stackId ?? "")?.[1];
  const prefix = `arn:${partition}:cloudformation:${stack.region}:${receipt.account}:`;
  if (
    !partition ||
    !stackId?.startsWith(`${prefix}stack/${stack.name}/`) ||
    !changeSetId?.startsWith(`${prefix}changeSet/${prepared.changeSetName}/`) ||
    !token ||
    (prepared.stackId !== null && prepared.stackId !== stackId)
  )
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("ExecuteChangeSet", stack.name),
    );

  const ref = { region: stack.region, stack: stack.name, exact: { stackId, owner: receipt.install_id } };
  const observed = () => deps.stackOps.window.stackOperation(ref);
  await readCloudFormationOutcome({
    operation: "ExecuteChangeSet",
    target: stackId,
    sleep: deps.sleep,
    async read() {
      return (await observed()) === token ? { accepted: undefined } : null;
    },
  });
  const watched = await watchStack(deps, {
    stack: stackId,
    since: new Date(receipt.ts),
    budgetMs,
  });
  if (
    watched.end !== "terminal" ||
    (await observed()) !== token ||
    (await readWindowHold(deps.stackOps.window)) !== null
  )
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("ExecuteChangeSet", stackId),
    );
  return { stackId, changeSetId, watched };
}

/**
 * The act's change set created through its stack ops: a lost reply is read back by its exact name on its stack.
 * The send itself stays at the act engine's call site, inside the window it opened; only its reconciliation lives here.
 */
export function createPreparedChangeSet(
  deps: ExecuteActDeps,
  prepared: Prepared,
  sleep: (ms: number) => Promise<void>,
  send: () => ReturnType<LocalStackOps["createChangeSet"]>,
) {
  const stack = prepared.act.stack;
  if (stack === undefined) throw new Error("no stack to act on");
  return guardedCloudFormationSend<Awaited<ReturnType<LocalStackOps["createChangeSet"]>>>({
    operation: "CreateChangeSet",
    target: prepared.stackId ?? stack.name,
    send,
    read: async () => {
      try {
        const described = await deps.aws.call(
          "cloudformation",
          "DescribeChangeSet",
          { StackName: prepared.stackId ?? stack.name, ChangeSetName: prepared.changeSetName },
          ChangeSetOut,
        );
        return described.ChangeSetName === prepared.changeSetName &&
          described.ChangeSetId !== undefined &&
          (prepared.stackId === null || described.StackId === prepared.stackId)
          ? { accepted: { id: described.ChangeSetId, stackId: described.StackId ?? null } }
          : null;
      } catch (e) {
        if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
          return { notPresent: true as const };
        throw e;
      }
    },
    sleep,
  });
}

/**
 * The change set of an act that will not execute is deleted, and the sentence says so. A delete that fails is said as
 * plainly: the change set is then still on the stack, named, and the person may delete it.
 */
export async function dropPreparedChangeSet(
  deps: ExecuteActDeps,
  at: { changeSetId: string; stackId: string; region: string },
): Promise<string> {
  try {
    await guardedCloudFormationSend({
      operation: "DeleteChangeSet",
      target: at.changeSetId,
      send: () => deps.stackOps.deleteChangeSet(at),
      read: async () => {
        try {
          await deps.aws.call("cloudformation", "DescribeChangeSet", { ChangeSetName: at.changeSetId }, ChangeSetOut);
          return null;
        } catch (e) {
          if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
            return { accepted: undefined };
          throw e;
        }
      },
      sleep: deps.sleep,
    });
    return `Change set ${at.changeSetId} was deleted.`;
  } catch (e) {
    if (e instanceof CloudFormationOutcomeUnknown)
      return formatSetupRefusal(
        "CFN_OUTCOME_UNKNOWN",
        "APPROVED",
        `Change set ${at.changeSetId} could not be verified deleted and was not sent again; run the step again to read it.`,
      );
    const why = e instanceof AwsCallError ? e.code : "an error";
    return `Change set ${at.changeSetId} could not be deleted (${why}) and stays on the stack, unexecuted.`;
  }
}
